change: §8.5: CloudEvents one event per post: `format = "cloudevents_structured"` (`application/cloudevents+json`) and `"cloudevents_binary"` (`ce-*` headers, the teisync event as the body)
why: Receivers that don't take CloudEvents batches (#197)
